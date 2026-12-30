// SPDX-License-Identifier: GPL-3.0-only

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
