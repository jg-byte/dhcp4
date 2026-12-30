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
mod properties {
    use proptest::prelude::{any, prop, prop_assert, prop_assert_eq, prop_oneof, proptest};
    use serde_json::json;

    use crate::config::ServerOptions;
    use crate::server;

    const BASE: &str = "iface=lan,server=192.0.2.1,cidr=192.0.2.0/24";

    proptest! {
        #[test]
        fn lease_and_mtu_have_the_same_limits_in_both_formats(
            amount in prop_oneof![0..=180u32, 0..=604_801u32, any::<u32>()],
            (suffix, factor) in prop::sample::select(vec![("", 1u64), ("s", 1), ("m", 60), ("h", 3600), ("d", 86400)]),
            mtu in 0..=10_000u16,
        ) {
            let lease = format!("{amount}{suffix}");
            let seconds = u64::from(amount) * factor;
            let valid = (60..=604_800).contains(&seconds) && (576..=9000).contains(&mtu);
            let doc = json!({"pools":[{"iface":"lan","server":"192.0.2.1",
                "cidr":"192.0.2.0/24","lease":lease,"mtu":mtu}]});
            let file = ServerOptions::from_json(doc.to_string().as_bytes());
            let inline = server::parse_pool_spec(&format!("{BASE},lease={lease},mtu={mtu}"));
            prop_assert_eq!(file.is_ok(), valid);
            prop_assert_eq!(inline.is_ok(), valid);
            if let (Ok(file), Ok((iface, pool))) = (file, inline) {
                prop_assert!(file.pools().eq([(&iface, &pool)]));
                prop_assert_eq!(u64::from(pool.lease_secs.get()), seconds);
                prop_assert_eq!(pool.mtu.unwrap().get(), mtu);
            }
        }

        #[test]
        fn address_lists_preserve_order_and_reject_empty_elements(
            hosts in prop::collection::vec(2..=254u8, 1..=4),
            priority in any::<u16>(),
        ) {
            let mut ips: Vec<_> = hosts.iter().map(|n| format!("192.0.2.{n}")).collect();
            let list = ips.join(";");
            let dnr = format!("{priority}:dns.example:{list}");
            let spec = format!("{BASE},lease=1h,dns={list},ntp={list},dnr={dnr}");
            let doc = json!({"pools":[{"iface":"lan","server":"192.0.2.1",
                "cidr":"192.0.2.0/24","lease":"1h","dns":ips,"ntp":ips,"dnr":dnr}]});
            let (iface, cfg) = server::parse_pool_spec(&spec).unwrap();
            let file = ServerOptions::from_json(doc.to_string().as_bytes()).unwrap();
            prop_assert!(file.pools().eq([(&iface, &cfg)]));
            prop_assert!(cfg.dns_servers.iter().map(|ip| ip.get().octets()[3]).eq(hosts));
            prop_assert_eq!(&cfg.ntp_servers, &cfg.dns_servers);
            let encoded = cfg.dnr.unwrap();
            prop_assert_eq!(&encoded.as_bytes()[2..4], &priority.to_be_bytes());

            for at in 0..=ips.len() {
                ips.insert(at, String::new());
                let list = ips.join(";");
                let dnr = format!("{priority}:dns.example:{list}");
                for field in [format!("dns={list}"), format!("ntp={list}"), format!("dnr={dnr}")] {
                    let spec = format!("{BASE},lease=1h,{field}");
                    prop_assert!(server::parse_pool_spec(&spec).is_err());
                }
                let doc = json!({"pools":[{"iface":"lan","server":"192.0.2.1",
                    "cidr":"192.0.2.0/24","lease":"1h","dnr":dnr}]});
                prop_assert!(ServerOptions::from_json(doc.to_string().as_bytes()).is_err());
                ips.remove(at);
            }
        }
    }
}
