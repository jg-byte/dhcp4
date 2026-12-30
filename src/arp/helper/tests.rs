// SPDX-License-Identifier: GPL-3.0-only

use std::net::Ipv4Addr;

use serde_json::Value;

use super::options::{self, Layout, Options};
use crate::arp::engine::Allowed;
use crate::config::ServerOptions;
use crate::netlink::IfaceName;
use crate::server::activation::SocketRole;
use crate::server::{self, MonoTime, Pool};

fn iface(name: &str) -> IfaceName {
    IfaceName::parse(name).unwrap()
}

fn pool() -> Allowed {
    Allowed::new(std::iter::once(
        Ipv4Addr::new(192, 0, 2, 10)..=Ipv4Addr::new(192, 0, 2, 20),
    ))
}

fn options(names: &[&str]) -> Options {
    Options::try_new(names.iter().map(|name| (iface(name), pool())).collect()).unwrap()
}

#[test]
fn options_name_each_interface_once() {
    assert_eq!(
        Options::try_new(Vec::new()),
        Err("no interface to probe on".into())
    );
    assert_eq!(
        Options::try_new(vec![(iface("lan0"), pool()), (iface("lan0"), pool())]),
        Err("lan0: allowed more than once".into())
    );
    assert_eq!(
        Options::try_new(vec![(iface("lan0"), Allowed::default())]),
        Err("lan0: no address to probe".into())
    );
    assert_eq!(options(&["lan0", "lan1"]).links().len(), 2);
}

#[test]
fn sockets_are_found_in_any_order() {
    let roles = [
        SocketRole::ArpIpc,
        SocketRole::Arp(iface("lan1")),
        SocketRole::Arp(iface("lan0")),
    ];
    assert_eq!(
        options::layout(&roles, &options(&["lan0", "lan1"])),
        Ok(Layout {
            arp: vec![2, 1],
            ipc: Some(0)
        })
    );
}

#[test]
fn supervised_helpers_only_inherit_packet_sockets() {
    let mut config: Value =
        serde_json::from_slice(include_bytes!("../../../examples/server.json")).unwrap();
    config["arpProbe"] = true.into();
    config["arpHelper"] = serde_json::json!({
        "socket": "/run/dhcp4arp/socket", "serverUid": 100, "helperUid": 101
    });
    let server = ServerOptions::from_json(&serde_json::to_vec(&config).unwrap()).unwrap();
    let config = Options::for_server(&server).unwrap();
    let arp = SocketRole::Arp(config.links()[0].0);
    assert_eq!(
        options::layout(&[arp], &config),
        Ok(Layout {
            arp: vec![0],
            ipc: None
        })
    );
    assert!(options::layout(&[arp, SocketRole::ArpIpc], &config).is_err());
    assert!(options::layout(&[], &config).is_err());
}

#[test]
fn exactly_the_sockets_it_needs_are_accepted() {
    let options = options(&["lan0"]);
    let arp = SocketRole::Arp(iface("lan0"));
    for (roles, error) in [
        (vec![SocketRole::ArpIpc], "arp.lan0: not inherited"),
        (vec![arp], "arp-ipc: not inherited"),
        (
            vec![arp, SocketRole::ArpIpc, SocketRole::Arp(iface("wan0"))],
            "arp.wan0: inherited for an interface not allowed",
        ),
        (
            vec![arp, SocketRole::ArpIpc, SocketRole::Dhcp(iface("lan0"))],
            "dhcp.lan0: belongs to dhcp4d, not the ARP helper",
        ),
        (
            vec![arp, SocketRole::ArpIpc, SocketRole::Control],
            "control: belongs to dhcp4d, not the ARP helper",
        ),
    ] {
        assert_eq!(
            options::layout(&roles, &options),
            Err(error.into()),
            "{roles:?}"
        );
    }
}

/// The helper may probe on each interface exactly the addresses dhcp4d's
/// pool for directly attached clients there allocates: not the rest of the
/// network, not the server's own address, not a relayed pool's.
#[test]
fn the_helper_allows_exactly_what_dhcp4d_allocates_directly() {
    let spec = |s: &str| server::parse_pool_spec(s).unwrap();
    let pools = [
        spec(
            "iface=lan0,server=192.0.2.1,cidr=192.0.2.0/24,lease=1h,start=192.0.2.100,\
             end=192.0.2.150,exclude=192.0.2.110,reserve=02:00:00:00:00:01=192.0.2.7,reserve=02:00:00:00:00:02=192.0.2.120",
        ),
        // Relayed clients on lan0's link are never probed.
        spec(
            "iface=lan0,server=198.51.100.1,cidr=198.51.100.0/24,lease=1h,relay=192.0.2.2=198.51.100.2",
        ),
        spec(
            "iface=lan1,server=203.0.113.1,cidr=203.0.113.0/28,lease=1h,reservationsOnly=true,reserve=02:00:00:00:00:03=203.0.113.5",
        ),
    ];
    let server = ServerOptions::try_new(pools.clone(), None).unwrap();
    assert_eq!(
        Options::for_server(&server),
        Err("ARP probing is not enabled in these settings (arpProbe, --arp-probe)".into())
    );
    let options = Options::for_server(&server.with_arp_probe(true)).unwrap();
    let names: Vec<_> = options.links().iter().map(|(i, _)| i.to_string()).collect();
    assert_eq!(names, ["lan0", "lan1"]);
    let links_and_pools = options.links().iter().zip([&pools[0], &pools[2]]);
    for ((iface, allowed), (_, cfg)) in links_and_pools {
        let pool = Pool::new(cfg.clone()).unwrap();
        let slots: Vec<u32> = pool
            .addresses(MonoTime::default())
            .map(|view| u32::from(view.addr))
            .collect();
        let subnet = cfg.subnet.cidr();
        for host in subnet.network().to_bits()..=subnet.broadcast().to_bits() {
            let address = Ipv4Addr::from(host);
            assert_eq!(
                allowed.contains(address),
                slots.contains(&host),
                "{iface} {address}"
            );
        }
    }
}

#[test]
fn a_remote_first_pool_never_grants_local_probe_access() {
    let pools = [
        "iface=wan,server=192.0.2.1,cidr=10.1.0.0/24,lease=1h,relay=192.0.2.2=10.1.0.1",
        "iface=wan,server=10.2.0.1,cidr=10.2.0.0/24,lease=1h,relay=192.0.2.2=10.2.0.2",
        "iface=lan,server=10.3.0.1,cidr=10.3.0.0/24,lease=1h",
    ]
    .map(|spec| server::parse_pool_spec(spec).unwrap());
    let server = ServerOptions::try_new(pools, None)
        .unwrap()
        .with_arp_probe(true);
    let options = Options::for_server(&server).unwrap();
    assert_eq!(options.links().len(), 1);
    assert_eq!(options.links()[0].0, iface("lan"));
}
