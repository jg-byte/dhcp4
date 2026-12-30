// SPDX-License-Identifier: GPL-3.0-only

use std::net::Ipv4Addr;
use std::num::NonZeroU32;

use crate::lease::{Ipv4Cidr, UnicastIpv4};
use crate::server::{self, MAX_POOL_SIZE, Pool};

#[test]
fn default_range_for_slash_24_and_boundaries() {
    let cidr24: Ipv4Cidr = "192.168.10.0/24".parse().unwrap();
    let gw_low: UnicastIpv4 = "192.168.10.1".parse().unwrap();
    let (s, e) = server::default_pool_range(cidr24, gw_low).unwrap();
    assert_eq!(s.get(), Ipv4Addr::new(192, 168, 10, 100));
    assert_eq!(e.get(), Ipv4Addr::new(192, 168, 10, 254));

    // Server at top host uses the lower side.
    let gw_high: UnicastIpv4 = "192.168.10.254".parse().unwrap();
    let (s, e) = server::default_pool_range(cidr24, gw_high).unwrap();
    assert_eq!(s.get(), Ipv4Addr::new(192, 168, 10, 1));
    assert_eq!(e.get(), Ipv4Addr::new(192, 168, 10, 253));

    // /30 has two usable hosts (.1 and .2).
    let cidr30: Ipv4Cidr = "192.168.10.0/30".parse().unwrap();
    let (s, e) = server::default_pool_range(cidr30, gw_low).unwrap();
    assert_eq!(s.get(), Ipv4Addr::new(192, 168, 10, 2));
    assert_eq!(e.get(), Ipv4Addr::new(192, 168, 10, 2));

    // /22 uses upper hosts starting at .0.100 through .3.254.
    let cidr22: Ipv4Cidr = "10.20.0.0/22".parse().unwrap();
    let gw22: UnicastIpv4 = "10.20.0.1".parse().unwrap();
    let (s, e) = server::default_pool_range(cidr22, gw22).unwrap();
    assert_eq!(s.get(), Ipv4Addr::new(10, 20, 0, 100));
    assert_eq!(e.get(), Ipv4Addr::new(10, 20, 3, 254));

    // /16 clamps to MAX_POOL_SIZE hosts.
    let cidr16: Ipv4Cidr = "10.20.0.0/16".parse().unwrap();
    let (s, e) = server::default_pool_range(cidr16, gw22).unwrap();
    assert_eq!(s.get(), Ipv4Addr::new(10, 20, 0, 100));
    let span = u32::from(e.get()) - u32::from(s.get()) + 1;
    assert_eq!(span as usize, MAX_POOL_SIZE);

    // /28 has <150 upper hosts, so starts immediately after server_id.
    let cidr28: Ipv4Cidr = "192.168.10.0/28".parse().unwrap();
    let (s, e) = server::default_pool_range(cidr28, gw_low).unwrap();
    assert_eq!(s.get(), Ipv4Addr::new(192, 168, 10, 2));
    assert_eq!(e.get(), Ipv4Addr::new(192, 168, 10, 14));

    // /31 and out-of-subnet server are rejected.
    let cidr31: Ipv4Cidr = "192.168.10.0/31".parse().unwrap();
    assert_eq!(server::default_pool_range(cidr31, gw_low), None);
    let outside: UnicastIpv4 = "192.168.20.1".parse().unwrap();
    assert_eq!(server::default_pool_range(cidr24, outside), None);
}

#[test]
fn parses_cidr_and_duration_and_builds_valid_pool() {
    let (iface, cfg) = server::parse_pool_spec(
        "iface=vlan10,server=192.168.10.1,cidr=192.168.10.0/24,lease=12h,router=192.168.10.1,dns=192.168.10.1;9.9.9.9,reserve=02:11:22:33:44:55=192.168.10.50",
    )
    .unwrap();
    assert_eq!(iface.as_str(), "vlan10");
    assert_eq!(cfg.subnet.prefix().get(), 24);
    assert_eq!(cfg.pool_start.get(), Ipv4Addr::new(192, 168, 10, 100));
    assert_eq!(cfg.pool_end.get(), Ipv4Addr::new(192, 168, 10, 254));
    assert_eq!(cfg.lease_secs, NonZeroU32::new(43_200).unwrap());
    assert_eq!(cfg.dns_servers.len(), 2);
    assert!(Pool::new(cfg).is_some());
}

#[test]
fn parses_explicit_range_and_legacy_mask() {
    let (_, cfg_cidr) = server::parse_pool_spec(
        "iface=vlan20,server=192.168.20.1,cidr=192.168.20.0/24,start=192.168.20.150,end=192.168.20.200,lease=30m",
    )
    .unwrap();
    assert_eq!(cfg_cidr.pool_start.get(), Ipv4Addr::new(192, 168, 20, 150));
    assert_eq!(cfg_cidr.pool_end.get(), Ipv4Addr::new(192, 168, 20, 200));
    assert_eq!(cfg_cidr.lease_secs.get(), 1_800);
    assert!(Pool::new(cfg_cidr).is_some());

    let (_, cfg_mask) =
        server::parse_pool_spec("iface=vlan30,server=192.168.30.1,mask=255.255.255.0,lease=43200")
            .unwrap();
    assert_eq!(cfg_mask.subnet.prefix().get(), 24);
    assert_eq!(cfg_mask.pool_start.get(), Ipv4Addr::new(192, 168, 30, 100));
    assert_eq!(cfg_mask.pool_end.get(), Ipv4Addr::new(192, 168, 30, 254));
    assert!(Pool::new(cfg_mask).is_some());
}

#[test]
fn rejects_invalid_pool_specs() {
    // Conflicting cidr= and mask=.
    assert!(
        server::parse_pool_spec(
            "iface=vlan10,server=192.168.10.1,cidr=192.168.10.0/24,mask=255.255.255.0,lease=12h"
        )
        .is_err()
    );
    // Partial range.
    assert!(
        server::parse_pool_spec(
            "iface=vlan10,server=192.168.10.1,cidr=192.168.10.0/24,start=192.168.10.100,lease=12h"
        )
        .is_err()
    );
    // Server outside CIDR.
    assert!(
        server::parse_pool_spec("iface=vlan10,server=192.168.20.1,cidr=192.168.10.0/24,lease=12h")
            .is_err()
    );
    // Invalid duration.
    assert!(
        server::parse_pool_spec("iface=vlan10,server=192.168.10.1,cidr=192.168.10.0/24,lease=0h")
            .is_err()
    );
    // Prefix > 30.
    assert!(
        server::parse_pool_spec("iface=vlan10,server=192.168.10.1,cidr=192.168.10.0/31,lease=12h")
            .is_err()
    );
}

#[cfg(not(any(kani, miri)))]
mod properties;
